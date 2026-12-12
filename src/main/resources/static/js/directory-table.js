/*
 * Shared wiring for the two directory search tables.
 *
 * DataTables owns paging, ordering, the global search box and the per-column search inputs;
 * all of that is posted as the request body and turned into a query server side. The extra
 * filters this application adds (certificate state, point of contact) are query parameters
 * instead, so changing one just points the table's ajax URL somewhere new and reloads.
 *
 * Presentation is Tabler's: status pills are Tabler badges, the expand affordance is a
 * Tabler icon, and DataTables renders through its Bootstrap 5 integration so its own
 * furniture matches the card it sits in.
 */
(function (window, $) {
    'use strict';

    var MS_PER_DAY = 86400000;

    /**
     * Every table built on this page.
     *
     * Held here rather than hung off the DataTables API object, because $().DataTable()
     * hands back a fresh wrapper on each call - anything attached to one instance is not
     * there on the next.
     */
    var tables = [];

    /** Tabler's light-tint badge colours, one per certificate state. */
    var STATUS_BADGE = {
        VALID: 'bg-green-lt',
        EXPIRING_SOON: 'bg-yellow-lt',
        EXPIRED: 'bg-red-lt',
        NONE: 'bg-secondary-lt'
    };

    /**
     * The CSRF token the server rendered into the page, as request headers.
     *
     * <p>Every request the tables make is a POST, so each one carries it. jQuery's own calls
     * get it from $.ajaxSetup, once, below. DataTables 3 makes its requests itself rather
     * than through jQuery, so $.ajaxSetup never reaches them: the tables' ajax options carry
     * the header themselves (see initTable).
     */
    function csrfHeaders() {
        var token = $('meta[name="_csrf"]').attr('content');
        var header = $('meta[name="_csrf_header"]').attr('content');
        var headers = {};
        if (token && header) {
            headers[header] = token;
        }
        return headers;
    }

    $(function () {
        var headers = csrfHeaders();
        if (Object.keys(headers).length > 0) {
            $.ajaxSetup({headers: headers});
        }
    });

    /**
     * Where the application is, with a trailing slash: '/', or '/ca/' when it is served under
     * a context path (server.servlet.context-path). The layout renders it into every page.
     */
    var base = (function () {
        var meta = document.querySelector('meta[name="cert-alert-base"]');
        var value = (meta && meta.getAttribute('content')) || '/';
        return value.charAt(value.length - 1) === '/' ? value : value + '/';
    })();

    /**
     * A path of this application as the browser has to ask for it: '/api/v1/sync' is
     * '/api/v1/sync' at the root and '/ca/api/v1/sync' under a context path of /ca.
     *
     * <p>Every URL a script builds goes through here (FE-9). The server's own links carry the
     * context path already; a script that wrote '/api/v1/...' as it stands asked the root of
     * the host, which under a context path is somebody else's - every table empty, every
     * button answered 404, and a lapsed session sent to a sign-in page that is not there.
     * Paths are written from the application's root, as the server maps them, and so are the
     * ones the server hands back to be followed (a job's statusUrl, a notification's link).
     */
    function url(path) {
        return base + String(path).replace(/^\/+/, '');
    }

    /** Whether this copy is a demo, where a refusal means something else entirely. */
    var demo = document.querySelector('meta[name="cert-alert-demo"]') !== null;

    /**
     * A refusal, and what to do about it.
     *
     * <p>A 401 means the session lapsed while the page stayed open, and the place to go is
     * the sign-in page: better than a table that silently stops updating. A 403 may mean the
     * same, or that this person may not do what they asked; only the first goes to sign in
     * (FE-3), the second is said where they are. On a demo it means the demo refusing to be changed - there is no
     * sign-in page to go to, and bouncing somebody to one they cannot use is the worst
     * possible answer to a button they were invited to press. So it says what happened and
     * leaves them where they are.
     */
    function handleUnauthorized(xhr) {
        var license = licenseRefusal(xhr);
        if (license) {
            sayLicenseRefused(license, xhr);
            return true;
        }
        if (demo && xhr.status === 403) {
            sayItIsADemo(xhr);
            return true;
        }
        if (xhr.status === 401) {
            window.location.href = url('/login');
            return true;
        }
        if (xhr.status === 403) {
            // A refusal of something this person may not do, or a session that lapsed (its
            // CSRF token goes with it, so a change is refused before anyone is asked who it
            // is). A cheap read tells the two apart: it is refused only in the second case.
            $.ajax({url: url('/api/v1/notifications/unread-count'), type: 'GET', global: false})
                .done(function () {
                    sayItIsADemo(xhr, NOT_ALLOWED);
                })
                .fail(function (check) {
                    if (check.status === 401 || check.status === 403) {
                        window.location.href = url('/login');
                    } else {
                        sayItIsADemo(xhr, NOT_ALLOWED);
                    }
                });
            return true;
        }
        return false;
    }

    /**
     * Starts a job that runs in the background - a sweep, a revocation check, the round-up
     * - and waits for it. The request answers 202 with a run to ask after; this asks until
     * the run has finished, then resolves with what the job returned, or rejects with
     * something shaped like a failed request ({status, responseJSON.detail}), so callers
     * keep their .done and .fail handlers. A refusal of the request itself (401, 403, a
     * license) rejects with the request as it was. start is where to POST, built with url().
     *
     * It stops asking after JOB_WAIT: a run left marked as running by a replica that died
     * would otherwise be asked after every five seconds for as long as the tab stayed open -
     * and each asking keeps the session from ever timing out. The run itself goes on.
     */
    var JOB_WAIT = 2 * 60 * 60 * 1000;

    function runJob(start) {
        var deferred = $.Deferred();
        var delay = 1000;
        var giveUpAt = Date.now() + JOB_WAIT;

        function ask(statusUrl) {
            $.getJSON(statusUrl)
                .done(function (run) {
                    if (!run.finished && Date.now() > giveUpAt) {
                        deferred.reject({
                            status: 504,
                            responseJSON: {detail: 'it is still running after two hours; this page has stopped '
                                + 'waiting for it, and its result will be in the job history'},
                            run: run
                        });
                        return;
                    }
                    if (!run.finished) {
                        window.setTimeout(function () {
                            ask(statusUrl);
                        }, delay);
                        delay = Math.min(delay * 1.5, 5000);
                        return;
                    }
                    if (run.state === 'SUCCEEDED') {
                        deferred.resolve(run.result, run);
                        return;
                    }
                    deferred.reject({
                        status: run.state === 'SKIPPED' ? 409 : 500,
                        responseJSON: {detail: run.error || ('the run ' + run.state.toLowerCase())},
                        run: run
                    });
                })
                .fail(function (xhr) {
                    deferred.reject(xhr);
                });
        }

        $.ajax({url: start, type: 'POST'})
            .done(function (run, textStatus, xhr) {
                if (xhr.status !== 202 || !run || !run.statusUrl) {
                    // An endpoint that answered straight away.
                    deferred.resolve(run);
                    return;
                }
                // The server names the run from the application's root.
                ask(url(run.statusUrl));
            })
            .fail(function (xhr) {
                deferred.reject(xhr);
            });
        return deferred.promise();
    }

    // Every refusal, wherever it came from. Each page's own handler says something
    // sensible for the deployment it was written for - "only an administrator can change
    // this" - and on a demo all of those are wrong in the same way: the visitor is an
    // administrator, and it is the demo that refused. One hook catches the lot, including
    // whatever is written next.
    if (demo) {
        $(document).ajaxError(function (event, xhr) {
            if (xhr.status === 403) {
                sayItIsADemo(xhr);
            }
        });
    }

    /**
     * A refusal from the license rather than from security: the application is unlicensed,
     * read-only, or the license does not include what was asked for. The problem detail
     * says which, in "error". Null for anything else.
     */
    function licenseRefusal(xhr) {
        if (!xhr || xhr.status !== 403) {
            return null;
        }
        var body = xhr.responseJSON;
        if (!body && xhr.responseText) {
            try {
                body = JSON.parse(xhr.responseText);
            } catch (ignored) {
                body = null;
            }
        }
        return body && /^(license_required|license_read_only|feature_not_licensed)$/.test(body.error || '')
            ? body : null;
    }

    /**
     * Unlicensed: reload, and the server sends the page to the license screen. Otherwise say
     * why, in the same notice the demo uses - sending somebody to the sign-in page for a
     * license refusal would be no answer at all.
     */
    function sayLicenseRefused(body, xhr) {
        if (body.error === 'license_required') {
            window.location.reload();
            return;
        }
        sayItIsADemo(xhr);
    }

    // Every license refusal, wherever it came from - a button on any page.
    $(document).ajaxError(function (event, xhr) {
        var license = licenseRefusal(xhr);
        if (license && !demo) {
            sayLicenseRefused(license, xhr);
        }
    });

    var demoNoticeTimer = null;
    var DEMO_REFUSAL = 'This is a read-only demo \u2014 nothing here can be changed.';
    var NOT_ALLOWED = 'You are not allowed to do that.';

    /**
     * One notice at a time, wherever on the page the button was.
     *
     * <p>Prefers what the refusal itself said. The rule lives in the security
     * configuration, and a copy of its wording here is a copy that goes stale; the literal
     * is only for a refusal that arrived without one.
     */
    function sayItIsADemo(xhr, fallback) {
        var said = null;
        try {
            if (xhr && xhr.responseJSON) {
                said = xhr.responseJSON.detail;
            } else if (xhr && xhr.responseText) {
                said = JSON.parse(xhr.responseText).detail;
            }
        } catch (ignored) {
            // Not problem detail. The literal below says the same thing.
            said = null;
        }
        var notice = document.getElementById('demo-notice');
        if (!notice) {
            notice = document.createElement('div');
            notice.id = 'demo-notice';
            notice.className = 'demo-notice';
            notice.setAttribute('role', 'status');
            document.body.appendChild(notice);
        }
        notice.textContent = said || fallback || DEMO_REFUSAL;
        notice.classList.add('is-shown');
        window.clearTimeout(demoNoticeTimer);
        demoNoticeTimer = window.setTimeout(function () {
            notice.classList.remove('is-shown');
        }, 4000);
    }

    function escapeHtml(value) {
        if (value === null || value === undefined) {
            return '';
        }
        return String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    /** A cell's value as text when shown, and as itself for sorting and searching. */
    function escapedForDisplay(value, type) {
        return type === 'display' ? escapeHtml(value) : value;
    }

    function text(value, fallback) {
        if (value === null || value === undefined || value === '') {
            return '<span class="text-secondary">' + escapeHtml(fallback || '—') + '</span>';
        }
        return escapeHtml(value);
    }

    function icon(name, extraClass) {
        return '<svg class="icon ' + (extraClass || '') + '"><use href="#icon-' + name + '"></use></svg>';
    }

    /** The control that opens a row's certificates: a button, named and stateful for assistive technology. */
    function expandButton() {
        return '<button type="button" class="btn btn-ghost-secondary btn-icon btn-sm expand-toggle" '
            + 'aria-expanded="false" aria-label="Show certificates">'
            + '<svg class="icon" aria-hidden="true"><use href="#icon-plus"></use></svg></button>';
    }

    function setExpanded($button, open) {
        $button.attr('aria-expanded', String(open))
            .attr('aria-label', open ? 'Hide certificates' : 'Show certificates')
            .find('use').attr('href', '#icon-' + (open ? 'minus' : 'plus'));
    }

    /** Dates render as plain UTC days: the audience cares about the day, not the second. */
    function formatDate(iso) {
        if (!iso) {
            return null;
        }
        var parsed = new Date(iso);
        return isNaN(parsed.getTime()) ? null : parsed.toISOString().slice(0, 10);
    }

    function daysUntil(iso) {
        if (!iso) {
            return null;
        }
        var parsed = new Date(iso);
        return isNaN(parsed.getTime()) ? null : Math.floor((parsed.getTime() - Date.now()) / MS_PER_DAY);
    }

    /**
     * A certificate state. What needs attention - expiring, expired - is a tinted badge;
     * what does not - valid, or no certificate at all - is quiet text with a dot, so a table
     * of mostly healthy entries does not shout on every row. The words say the state either
     * way; colour only helps.
     */
    function statusBadge(status) {
        var key = status || 'NONE';
        var label = key.replace('_', ' ').toLowerCase();
        var text = escapeHtml(label.charAt(0).toUpperCase() + label.slice(1));
        if (key === 'VALID' || key === 'NONE') {
            return '<span class="status-quiet status-' + key.toLowerCase() + '">' + text + '</span>';
        }
        return '<span class="badge ' + (STATUS_BADGE[key] || 'bg-secondary-lt') + '">' + text + '</span>';
    }

    /** Expiry date plus how long is left, which is what people actually scan the column for. */
    function expiryCell(iso) {
        var formatted = formatDate(iso);
        if (!formatted) {
            return '<span class="text-secondary">—</span>';
        }
        var days = daysUntil(iso);
        var suffix = '';
        if (days !== null) {
            suffix = days < 0
                ? '<span class="days">' + Math.abs(days) + 'd ago</span>'
                : '<span class="days">in ' + days + 'd</span>';
        }
        return escapeHtml(formatted) + suffix;
    }

    function debounce(fn, wait) {
        var timer = null;
        return function () {
            var context = this;
            var args = arguments;
            window.clearTimeout(timer);
            timer = window.setTimeout(function () {
                fn.apply(context, args);
            }, wait);
        };
    }

    function buildUrl(endpoint, filters) {
        var params = new URLSearchParams();
        Object.keys(filters).forEach(function (key) {
            var value = filters[key];
            if (value !== null && value !== undefined && value !== '') {
                params.append(key, value);
            }
        });
        var query = params.toString();
        return query ? endpoint + '?' + query : endpoint;
    }

    /** Re-points a built table at a new filter set. */
    function reload(table, filters) {
        var entry = tables.find(function (candidate) {
            return candidate.table === table;
        });
        table.ajax.url(buildUrl(entry ? entry.endpoint : '', filters)).load();
    }

    /** Re-reads every table on the page and its roll-up, after something changed the data. */
    function refreshAll() {
        tables.forEach(function (entry) {
            entry.table.ajax.reload(null, false);
            if (entry.statsUrl) {
                loadStats(entry.statsUrl);
            }
        });
    }

    /** Renders the applied-filter summary shown beside the filter controls. */
    function describeFilters(filters) {
        var keys = Object.keys(filters);
        if (keys.length === 0) {
            return 'No extra filters';
        }
        return keys.map(function (key) {
            return '<span class="badge bg-blue-lt ms-1">' + escapeHtml(key + '=' + filters[key]) + '</span>';
        }).join('');
    }

    /** Fills the roll-up cards above the table. Counts are of the whole directory. */
    function loadStats(url) {
        $.getJSON(url).done(function (stats) {
            $('[data-stat="total"]').text(stats.total);
            Object.keys(stats.byStatus || {}).forEach(function (status) {
                $('[data-stat="' + status + '"]').text(stats.byStatus[status]);
            });
        });
    }

    /**
     * The names a certificate is good for, with what is worrying about them.
     *
     * <p>None of these is a fault in itself - a wildcard is a legitimate thing to issue - so
     * they read as things to look at, with the reason on the badge rather than in a legend
     * somewhere else.
     */
    function sanCell(certificate) {
        var names = text(certificate.subjectAlternativeNames);
        var count = certificate.subjectAltNameCount;
        var risks = certificate.risks || [];
        var badges = risks.map(function (risk) {
            return '<span class="badge ' + (risk.severe ? 'bg-red-lt' : 'bg-yellow-lt') + ' me-1"'
                + ' title="' + escapeHtml(risk.why) + '">' + escapeHtml(risk.label) + '</span>';
        }).join('');
        var summary = count ? '<div class="text-secondary small">' + count + ' name'
            + (count === 1 ? '' : 's') + '</div>' : '';
        return names + summary + (badges ? '<div class="mt-1">' + badges + '</div>' : '');
    }

    /**
     * What the key is allowed to do. It is what separates the two certificates a person
     * holds - one to sign with, one to be encrypted to - so it is worth a line of its own
     * rather than being left to whoever can read a key usage bit string.
     */
    function useCell(certificate) {
        var badge = '<span class="badge bg-blue-lt" title="' + escapeHtml(certificate.useDescription || '')
            + '">' + escapeHtml(certificate.use || '') + '</span>';
        var usages = certificate.keyUsages || [];
        return badge + (usages.length
            ? '<div class="text-secondary small mt-1">' + escapeHtml(usages.join(', ')) + '</div>'
            : '');
    }

    var REVOCATION_TONE = {
        GOOD: 'bg-green-lt',
        REVOKED: 'bg-red-lt',
        UNKNOWN: 'bg-yellow-lt',
        NOT_CHECKED: 'bg-secondary-lt'
    };

    /**
     * What the issuing authority says. Shown even when nothing has been asked yet, because
     * "not checked" is not the same as "not revoked" and an absent row reads like the
     * second one.
     */
    function revocationCell(certificate) {
        var tone = REVOCATION_TONE[certificate.revocationStatus] || 'bg-secondary-lt';
        var badge = '<span class="badge ' + tone + '">'
            + escapeHtml(certificate.revocationLabel || certificate.revocationStatus) + '</span>';
        var when = certificate.revokedAt
            ? ' <span class="text-secondary small">on ' + escapeHtml(formatDate(certificate.revokedAt))
              + (certificate.revocationReason ? ' (' + escapeHtml(certificate.revocationReason) + ')' : '')
              + '</span>'
            : '';
        var detail = certificate.revocationDetail
            ? '<div class="text-secondary small">' + escapeHtml(certificate.revocationDetail) + '</div>'
            : '';
        return badge + when + detail;
    }

    /** Renders the cached details of one certificate as a definition-style block. */
    function certificateBlock(certificate) {
        // What is read most first - state, names, validity, key and use, revocation - and the
        // identifiers and algorithms after, as on a details page.
        var rows = [
            ['Status', statusBadge(certificate.status)],
            ['Subject', text(certificate.subjectDn)],
            ['Issuer', text(certificate.issuerDn)],
            ['Valid', text(formatDate(certificate.notBefore)) + ' to ' + expiryCell(certificate.notAfter)],
            ['Key', text([certificate.keyAlgorithm, certificate.keySize ? certificate.keySize + ' bit' : null]
                .filter(Boolean).join(' '))],
            ['Use', useCell(certificate)],
            ['SANs', sanCell(certificate)],
            ['Revocation', revocationCell(certificate)],
            ['Serial', '<span class="mono">' + text(certificate.serialNumber) + '</span>'],
            ['Signature', text(certificate.signatureAlgorithm)],
            ['Hash', text(certificate.hashAlgorithm)],
            ['SHA-256', '<span class="mono">' + text(certificate.sha256Fingerprint) + '</span>']
        ];
        var body = rows.map(function (row) {
            return '<tr><th>' + row[0] + '</th><td>' + row[1] + '</td></tr>';
        }).join('');
        return '<div class="cert"><table>' + body + '</table></div>';
    }

    /** The directory entry itself, above its certificates. */
    function entryBlock(row, fields) {
        var body = fields
            .filter(function (field) { return row[field[1]]; })
            .map(function (field) {
                return '<tr><th>' + field[0] + '</th><td>' + text(row[field[1]]) + '</td></tr>';
            })
            .join('');
        return body ? '<div class="cert"><table>' + body + '</table></div>' : '';
    }

    function renderCertificates(certificates, row, entryFields, prefix, suffix) {
        var entry = (prefix || '') + (entryFields ? entryBlock(row, entryFields) : '');
        var body = (!certificates || certificates.length === 0)
            ? '<div class="text-secondary">This entry publishes no certificates.</div>'
            : certificates.map(certificateBlock).join('');
        return '<div class="cert-detail">' + entry + body + (suffix || '') + '</div>';
    }

    /**
     * Builds one search table.
     *
     * @param config.selector      table element to attach to
     * @param config.endpoint      DataTables endpoint
     * @param config.statsUrl      roll-up endpoint for the cards above the table
     * @param config.columns       DataTables column definitions
     * @param config.order         initial ordering
     * @param config.readFilters   returns the current extra filters as an object
     * @param config.filterInputs  elements that re-apply the filters when changed
     * @param config.detailUrl     given a row, the URL of its cached certificates
     * @param config.entryFields   [label, field] pairs shown above the certificates
     * @param config.emptyMessage  what an empty table says, when "nothing synced" is wrong
     * @param config.detailPrefix  HTML to put at the top of the expanded row
     * @param config.detailSuffix  HTML to put at the bottom of it
     * @param config.onDetailShown called once that row is in the document, to wire it up
     * @param config.searchInput   the page's own search box, in its filter bar, in place of
     *                             the one DataTables would draw above the table
     * @param config.columnChooser where to put the column chooser; columns with
     *                             visible: false start hidden and can be switched on
     * @param config.chooserId     the table's name for the chooser's stored choice
     */
    function initTable(config) {
        var $table = $(config.selector);

        var options = {
            serverSide: true,
            processing: true,
            deferRender: true,
            searchDelay: 400,
            pageLength: 25,
            lengthMenu: [10, 25, 50, 100],
            order: config.order || [],
            // Null fields are left out of the JSON, so a directory entry without an
            // attribute arrives without the key at all. DataTables warns about a missing
            // key unless the column says what to show instead.
            //
            // A column with no renderer of its own is escaped: without one DataTables writes
            // the value into the cell as HTML, and these values are directory attributes
            // anybody who can edit an entry chose (FE-2).
            columns: config.columns.map(function (column) {
                var withDefaults = $.extend({defaultContent: ''}, column);
                if (!withDefaults.render) {
                    withDefaults.render = escapedForDisplay;
                }
                return withDefaults;
            }),
            ajax: {
                url: buildUrl(config.endpoint, config.readFilters()),
                type: 'POST',
                headers: csrfHeaders(),
                contentType: 'application/json',
                data: function (request) {
                    return JSON.stringify(request);
                },
                error: function (xhr) {
                    if (handleUnauthorized(xhr)) {
                        return;
                    }
                    window.console && console.error('Table request failed', xhr.status, xhr.responseText);
                }
            },
            language: {
                processing: 'Loading…',
                emptyTable: config.emptyMessage || 'Nothing has been synced from the directory yet',
                zeroRecords: 'No entries match these filters',
                search: '',
                searchPlaceholder: 'Search all columns',
                lengthMenu: '_MENU_ per page'
            }
        };
        // With a search box of the page's own in the filter bar, nothing sits above the
        // table; the page size goes below it, beside the pages it sizes.
        if (config.searchInput) {
            options.layout = {
                topStart: null,
                topEnd: null,
                bottomStart: 'info',
                bottomEnd: ['pageLength', 'paging']
            };
        }
        var table = $table.DataTable(options);

        // ':visIdx' rather than a bare index: a hidden column leaves no footer cell, so
        // the DOM position of an input is its visible index, not its column index.
        //
        // A box marked data-filter is not a column search at all: its column is assembled
        // for display and is not something the database can be asked about, so the page
        // reads it into an extra filter instead. Those are wired by the page.
        //
        // Delegated from the table's container, so a box in a column that was hidden when
        // the table was built - DataTables detaches its cell until it is shown - works once
        // it is shown; and timed per box, so typing in a second box does not cancel the
        // first one's search (FE-6). The column is worked out when the search runs, since
        // showing or hiding columns moves the boxes.
        $(table.table().container()).on('input', 'tfoot input:not([data-filter])', function () {
            var input = this;
            window.clearTimeout(input.searchTimer);
            input.searchTimer = window.setTimeout(function () {
                var column = table.column($(input).closest('th').index() + ':visIdx');
                if (column.search() !== input.value) {
                    column.search(input.value).draw();
                }
            }, 350);
        });

        function applyFilters() {
            var filters = config.readFilters();
            reload(table, filters);
            if (config.onFiltersApplied) {
                config.onFiltersApplied(filters);
            }
        }

        (config.filterInputs || []).forEach(function (element) {
            if (!element) {
                return;
            }
            var event = element.tagName === 'INPUT' && element.type === 'text' ? 'input' : 'change';
            $(element).on(event, event === 'input' ? debounce(applyFilters, 400) : applyFilters);
        });

        // Expanding a row fetches the cached certificate detail on demand, so the table
        // itself never has to carry it.
        // The cell holds a real button, so the keyboard opens a row as the mouse does; its
        // state is said (aria-expanded) and the button kept, so focus stays where it was.
        $table.on('click', 'td.expand', function () {
            var $cell = $(this);
            var row = table.row($cell.closest('tr'));
            var $button = $cell.find('button.expand-toggle');
            if (row.child.isShown()) {
                row.child.hide();
                setExpanded($button, false);
                return;
            }
            setExpanded($button, true);
            row.child('<div class="cert-detail text-secondary">Loading…</div>').show();
            $.getJSON(config.detailUrl(row.data()))
                .done(function (certificates) {
                    // Closed again while it loaded: it stays closed, as the button says.
                    if (!row.child.isShown()) {
                        return;
                    }
                    var prefix = config.detailPrefix ? config.detailPrefix(row.data()) : '';
                    var suffix = config.detailSuffix ? config.detailSuffix(row.data()) : '';
                    row.child(renderCertificates(certificates, row.data(), config.entryFields, prefix, suffix))
                        .show();
                    if (config.onDetailShown) {
                        config.onDetailShown(row, $(row.child()));
                    }
                })
                .fail(function (xhr) {
                    if (handleUnauthorized(xhr) || !row.child.isShown()) {
                        return;
                    }
                    row.child('<div class="cert-detail text-secondary">Could not load certificate details.</div>')
                        .show();
                });
        });

        if (config.searchInput) {
            config.searchInput.addEventListener('input', debounce(function () {
                if (table.search() !== config.searchInput.value) {
                    table.search(config.searchInput.value).draw();
                }
            }, 400));
        }

        if (config.columnChooser && window.CertAlert.ColumnChooser) {
            window.CertAlert.ColumnChooser.forDataTable(table, config.columns, config.columnChooser,
                config.chooserId || $table.attr('id'));
        }

        tables.push({table: table, endpoint: config.endpoint, statsUrl: config.statsUrl});

        if (config.statsUrl) {
            loadStats(config.statsUrl);
        }
        if (config.onFiltersApplied) {
            config.onFiltersApplied(config.readFilters());
        }
        return table;
    }

    /**
     * Copies what a read-only field holds - a token or a secret shown once - and says on the
     * button whether it did (FE-8).
     *
     * <p>The clipboard can refuse: a permissions policy, a page that is not focused, a
     * connection that is not secure. Then the older way is tried, and when that fails too the
     * button says so and the field is left selected to be copied by hand. It used to say
     * "Copied" whatever happened, over a clipboard still holding something else, for a secret
     * that is never shown again.
     */
    function copyField(field, button) {
        var $button = $(button);
        field.select();
        function copied() {
            $button.text('Copied');
        }
        function byHand() {
            var done = false;
            try {
                field.select();
                done = document.execCommand('copy');
            } catch (ignored) {
                done = false;
            }
            if (done) {
                copied();
            } else {
                $button.text('Select and press Ctrl+C');
            }
        }
        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(field.value).then(copied, byHand);
        } else {
            byHand();
        }
    }

    /**
     * Sends a change with its button disabled until the answer arrives, so a double click
     * or a second Enter sends nothing more (FE-7). Returns the request, or null when one from
     * this button is still on its way.
     */
    function whileSending($button, send) {
        if ($button.prop('disabled') || $button.data('sending')) {
            return null;
        }
        $button.prop('disabled', true).data('sending', true);
        return send().always(function () {
            $button.prop('disabled', false).data('sending', false);
        });
    }

    var comboboxes = 0;

    /**
     * A text box with a list of suggestions under it that can be used from the keyboard as
     * well as the mouse (FE-4): ArrowDown from the box into the list, ArrowUp and ArrowDown
     * through it, Enter to pick, Escape to close; Tab moves into it too. The list closes when
     * focus leaves the box and the list together, not when it leaves the box - which used to
     * empty the list as Tab reached it. Marked up as an ARIA combobox.
     *
     * <p>Returns open(html) and close(); and search(url, params, done), which drops a
     * response that arrives after a newer search was made (FE-5).
     */
    function combobox($input, $menu) {
        if ($input.length === 0 || $menu.length === 0) {
            // Not on this page, or not for this person (a picker only an editor is given).
            var none = function () {};
            return {open: none, close: none, search: function () { return $.Deferred().reject().promise(); }};
        }
        var id = $menu.attr('id') || ('combobox-' + (++comboboxes));
        var $wrap = $input.closest('.contacts-search');
        if ($wrap.length === 0) {
            $wrap = $input.parent();
        }
        var latest = null;
        $menu.attr({id: id, role: 'listbox'});
        $input.attr({role: 'combobox', 'aria-autocomplete': 'list', 'aria-expanded': 'false', 'aria-controls': id});

        function items() {
            return $menu.find('.dropdown-item');
        }

        function open(html) {
            $menu.html(html).addClass('show');
            items().attr('role', 'option');
            $input.attr('aria-expanded', 'true');
        }

        function close() {
            $menu.removeClass('show').empty();
            $input.attr('aria-expanded', 'false');
        }

        $input.on('keydown', function (event) {
            if (event.key === 'ArrowDown' && $menu.hasClass('show')) {
                event.preventDefault();
                items().first().trigger('focus');
            } else if (event.key === 'Escape' && $menu.hasClass('show')) {
                event.preventDefault();
                close();
            }
        });
        // The keys in the list are taken on the window, in the capture phase. Bootstrap takes
        // them for every .dropdown-menu in a capture listener on the document, looking for the
        // menu's toggle button - which a suggestion list has none of, so it throws. A capture
        // listener on the window runs before it, and keeps the keys this list handles from it.
        window.addEventListener('keydown', function (event) {
            var item = event.target.closest ? event.target.closest('.dropdown-item') : null;
            if (!item || !$menu[0].contains(item)
                || (event.key !== 'ArrowDown' && event.key !== 'ArrowUp' && event.key !== 'Escape')) {
                return;
            }
            event.preventDefault();
            event.stopPropagation();
            var $all = items();
            var at = $all.index(item);
            if (event.key === 'ArrowDown') {
                $all.eq(Math.min(at + 1, $all.length - 1)).trigger('focus');
            } else if (event.key === 'ArrowUp') {
                (at <= 0 ? $input : $all.eq(at - 1)).trigger('focus');
            } else {
                close();
                $input.trigger('focus');
            }
        }, true);
        $wrap.on('focusout', function (event) {
            if (event.relatedTarget && $wrap[0].contains(event.relatedTarget)) {
                return;
            }
            // A click on a suggestion may not focus it (Safari), so give the click time to
            // land before closing; close only if focus did not come back in meanwhile.
            window.setTimeout(function () {
                if (!$wrap[0].contains(document.activeElement)) {
                    close();
                }
            }, 150);
        });

        function search(url, params, done) {
            if (latest) {
                latest.abort();
            }
            var request = latest = $.getJSON(url, params);
            request.done(function (rows) {
                if (request === latest) {
                    done(rows);
                }
            }).fail(function () {
                if (request === latest) {
                    close();
                }
            });
            return request;
        }

        return {open: open, close: close, search: search};
    }

    window.CertAlert = {
        combobox: combobox,
        whileSending: whileSending,
        copyField: copyField,
        initTable: initTable,
        describeFilters: describeFilters,
        reload: reload,
        refreshAll: refreshAll,
        loadStats: loadStats,
        escapeHtml: escapeHtml,
        url: url,
        handleUnauthorized: handleUnauthorized,
        runJob: runJob,
        JOB_WAIT: JOB_WAIT,
        isDemo: function () {
            return demo;
        },
        text: text,
        icon: icon,
        expandButton: expandButton,
        formatDate: formatDate,
        expiryCell: expiryCell,
        statusBadge: statusBadge
    };
})(window, jQuery);
